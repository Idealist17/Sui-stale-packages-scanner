from __future__ import annotations

import json
import shutil
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from .utils import norm_id

DEFAULT_GRAPHQL_ENDPOINT = "https://sui-mainnet.mystenlabs.com/graphql"
DEFAULT_RPC_ENDPOINT = "https://fullnode.mainnet.sui.io:443"
FALLBACK_GRAPHQL_ENDPOINTS = ["https://rpc.ankr.com/http/sui_graphql"]
PAGE_SIZE_CAP = 50


class SuiClientError(RuntimeError):
    pass


class GraphQLError(SuiClientError):
    pass


class JsonRpcError(SuiClientError):
    pass


@dataclass
class PackageVersion:
    package_id: str
    version: int
    published_at: Optional[str] = None
    publish_digest: Optional[str] = None
    checkpoint: Optional[int] = None
    type_origins: List[Dict[str, Any]] | None = None


class HttpJsonMixin:
    timeout: int
    retries: int
    debug: bool

    def _post_json(self, endpoint: str, payload_dict: Dict[str, Any], headers: Dict[str, str]) -> Dict[str, Any]:
        try:
            import curl_cffi.requests as crequests  # type: ignore

            resp = crequests.post(endpoint, json=payload_dict, headers=headers, timeout=self.timeout, impersonate="chrome")
            resp.raise_for_status()
            return resp.json()
        except ImportError:
            pass

        try:
            import requests  # type: ignore

            resp = requests.post(endpoint, json=payload_dict, headers=headers, timeout=self.timeout)
            resp.raise_for_status()
            return resp.json()
        except ImportError:
            pass

        curl_bin = shutil.which("curl")
        if curl_bin:
            cmd = [
                curl_bin,
                "--http1.1",
                "-sS",
                "--connect-timeout",
                str(self.timeout),
                "--max-time",
                str(self.timeout),
                endpoint,
                "-H",
                f"Content-Type: {headers['Content-Type']}",
                "-H",
                f"Accept: {headers['Accept']}",
                "-H",
                f"User-Agent: {headers['User-Agent']}",
                "--data",
                json.dumps(payload_dict, separators=(",", ":")),
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout + 5)
            if proc.returncode == 0:
                return json.loads(proc.stdout)
            if self.debug:
                stderr = (proc.stderr or "").strip()
                print(f"[debug] curl transport failed for {endpoint}: exit={proc.returncode} stderr={stderr}", file=sys.stderr)

        req = urllib.request.Request(endpoint, data=json.dumps(payload_dict).encode("utf-8"), headers=headers, method="POST")
        ctx = ssl.create_default_context()
        try:
            ctx.set_alpn_protocols(["http/1.1"])
        except NotImplementedError:
            pass
        with urllib.request.urlopen(req, timeout=self.timeout, context=ctx) as resp:
            raw = resp.read().decode("utf-8")
        return json.loads(raw)


class SuiGraphQL(HttpJsonMixin):
    def __init__(
        self,
        endpoint: str = DEFAULT_GRAPHQL_ENDPOINT,
        timeout: int = 30,
        retries: int = 3,
        debug: bool = False,
        allow_fallback: bool = True,
    ):
        self.requested_endpoint = endpoint
        self.allow_fallback = allow_fallback
        self.endpoints = [endpoint]
        if allow_fallback:
            for candidate in FALLBACK_GRAPHQL_ENDPOINTS:
                if candidate not in self.endpoints:
                    self.endpoints.append(candidate)
        self.disabled_endpoints: Set[str] = set()
        self.endpoint = endpoint
        self.timeout = timeout
        self.retries = retries
        self.debug = debug
        self._type_cache: Dict[str, Dict[str, Set[str]]] = {}
        self._attempted_endpoints: List[str] = []

    def query(self, query: str, variables: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        payload_dict = {"query": query, "variables": variables or {}}
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "sui-stale-package-scan/0.1",
        }
        last_error: Optional[Exception] = None
        usable_endpoints = [ep for ep in self.endpoints if ep not in self.disabled_endpoints] or list(self.endpoints)
        for endpoint in usable_endpoints:
            self.endpoint = endpoint
            if endpoint not in self._attempted_endpoints:
                self._attempted_endpoints.append(endpoint)
            transport_failed = True
            for attempt in range(1, self.retries + 1):
                try:
                    data = self._post_json(endpoint, payload_dict, headers)
                    if data.get("errors"):
                        raise GraphQLError(json.dumps(data["errors"], ensure_ascii=False, indent=2))
                    transport_failed = False
                    if endpoint != self.endpoints[0]:
                        self.endpoints = [endpoint] + [ep for ep in self.endpoints if ep != endpoint]
                    return data.get("data") or {}
                except (urllib.error.URLError, TimeoutError, OSError, GraphQLError, json.JSONDecodeError) as exc:
                    last_error = exc
                    if self.debug:
                        print(f"[debug] GraphQL {endpoint} attempt {attempt}/{self.retries} failed: {exc}", file=sys.stderr)
                    if isinstance(exc, GraphQLError):
                        transport_failed = False
                        raise
                    if attempt < self.retries:
                        time.sleep(0.7 * attempt)
            if transport_failed:
                self.disabled_endpoints.add(endpoint)
        raise GraphQLError(f"GraphQL request failed after {self.retries} attempts on {len(self.endpoints)} endpoint(s): {last_error}")

    def runtime_info(self) -> Dict[str, Any]:
        return {
            "requested_endpoint": self.requested_endpoint,
            "active_endpoint": self.endpoint,
            "fallback_enabled": self.allow_fallback,
            "fallback_candidates": [ep for ep in self.endpoints if ep != self.requested_endpoint],
            "attempted_endpoints": list(self._attempted_endpoints),
        }

    def introspect_type(self, name: str) -> Dict[str, Set[str]]:
        if name in self._type_cache:
            return self._type_cache[name]
        q = """
        query Introspect($name: String!) {
          __type(name: $name) {
            name
            kind
            fields { name }
            inputFields { name }
          }
        }
        """
        t = (self.query(q, {"name": name}).get("__type") or {})
        result = {
            "fields": {f["name"] for f in (t.get("fields") or [])},
            "inputFields": {f["name"] for f in (t.get("inputFields") or [])},
        }
        self._type_cache[name] = result
        return result

    def resolve_original_package_id(self, package_id: str) -> Tuple[str, Dict[str, Any]]:
        move_pkg_fields = self.introspect_type("MovePackage")["fields"]
        original_field = None
        for candidate in ("originalPackageId", "originalId", "originalPackage", "original_id"):
            if candidate in move_pkg_fields:
                original_field = candidate
                break
        if original_field:
            q = f"""
            query PackageRoot($id: SuiAddress!) {{
              package(address: $id) {{
                address
                version
                latestPackage {{ address version }}
                {original_field}
              }}
            }}
            """
            pkg = self.query(q, {"id": package_id}).get("package")
            if not pkg:
                raise GraphQLError(f"Package not found: {package_id}")
            raw_original = pkg.get(original_field)
            if isinstance(raw_original, dict):
                raw_original = raw_original.get("address") or raw_original.get("id")
            return norm_id(raw_original) or norm_id(pkg["address"]), pkg

        q = """
        query PackageRoot($id: SuiAddress!) {
          package(address: $id) {
            address
            version
            packageAt(version: 1) { address version }
          }
        }
        """
        pkg = self.query(q, {"id": package_id}).get("package")
        if not pkg:
            raise GraphQLError(f"Package not found: {package_id}")
        original = (pkg.get("packageAt") or {}).get("address") or pkg.get("address")
        return norm_id(original), pkg

    def fetch_package_versions(self, package_id: str, page_size: int = 50) -> List[PackageVersion]:
        versions: List[PackageVersion] = []
        after = None
        page_size = min(page_size, PAGE_SIZE_CAP)
        q = """
        query PackageVersions($id: SuiAddress!, $first: Int!, $after: String) {
          packageVersions(address: $id, first: $first, after: $after) {
            pageInfo { hasNextPage endCursor }
            nodes {
              address
              version
              typeOrigins { module struct definingId }
              previousTransaction {
                digest
                effects { timestamp checkpoint { sequenceNumber } }
              }
            }
          }
        }
        """
        while True:
            conn = self.query(q, {"id": package_id, "first": page_size, "after": after})["packageVersions"]
            for node in conn.get("nodes") or []:
                effects = (((node.get("previousTransaction") or {}).get("effects")) or {})
                checkpoint = effects.get("checkpoint") or {}
                versions.append(
                    PackageVersion(
                        package_id=norm_id(node["address"]),
                        version=int(node["version"]),
                        published_at=effects.get("timestamp"),
                        publish_digest=(node.get("previousTransaction") or {}).get("digest"),
                        checkpoint=int(checkpoint.get("sequenceNumber")) if checkpoint.get("sequenceNumber") is not None else None,
                        type_origins=node.get("typeOrigins") or [],
                    )
                )
            pi = conn.get("pageInfo") or {}
            if not pi.get("hasNextPage"):
                break
            after = pi.get("endCursor")
        versions.sort(key=lambda item: item.version)
        return versions

    def get_tx_filter_fields(self) -> List[str]:
        for type_name in ("TransactionFilter", "TransactionBlockFilter"):
            fields = self.introspect_type(type_name)["inputFields"]
            if not fields:
                continue
            if "affectedObject" in fields:
                return ["affectedObject"]
            fallback = [name for name in ("inputObject", "changedObject") if name in fields]
            if fallback:
                return fallback
        raise GraphQLError("No supported object filter field found in TransactionFilter/TransactionBlockFilter")

    def fetch_objects_by_type(self, type_tag: str, page_size: int = 50, max_objects: int = 10000) -> Tuple[List[Dict[str, Any]], bool]:
        objects: List[Dict[str, Any]] = []
        after = None
        scanned = 0
        truncated = False
        page_size = min(page_size, PAGE_SIZE_CAP)
        q = """
        query ObjectsByType($type: String!, $first: Int!, $after: String) {
          objects(first: $first, after: $after, filter: { type: $type }) {
            pageInfo { hasNextPage endCursor }
            nodes {
              address
              version
              digest
              previousTransaction { digest }
              asMoveObject {
                contents { type { repr } }
              }
              owner {
                __typename
                ... on Shared { initialSharedVersion }
              }
            }
          }
        }
        """
        while True:
            conn = self.query(q, {"type": type_tag, "first": page_size, "after": after})["objects"]
            for obj in conn.get("nodes") or []:
                scanned += 1
                owner = obj.get("owner") or {}
                owner_kind = owner.get("__typename") or "Unknown"
                objects.append(
                    {
                        "object_id": norm_id(obj["address"]),
                        "version": int(obj["version"]),
                        "digest": obj.get("digest"),
                        "type_tag": (((obj.get("asMoveObject") or {}).get("contents") or {}).get("type") or {}).get("repr") or type_tag,
                        "owner_kind": owner_kind,
                        "owner_address": None,
                        "initial_shared_version": owner.get("initialSharedVersion"),
                        "previous_tx": (obj.get("previousTransaction") or {}).get("digest"),
                    }
                )
                if max_objects and scanned >= max_objects:
                    truncated = True
                    return objects, truncated
            pi = conn.get("pageInfo") or {}
            if not pi.get("hasNextPage"):
                break
            after = pi.get("endCursor")
        return objects, truncated

    def fetch_transactions_for_object(
        self,
        object_id: str,
        package_ids: Set[str],
        filter_field: str,
        tx_limit: int,
        page_size: int,
        on_page: Optional[Callable[[List[Dict[str, Any]], Dict[str, Any]], None]] = None,
    ) -> List[Dict[str, Any]]:
        page_size = min(page_size, PAGE_SIZE_CAP)
        q = f"""
        query Txs($object: SuiAddress!, $last: Int!, $before: String) {{
          transactions(last: $last, before: $before, filter: {{ {filter_field}: $object }}) {{
            pageInfo {{ hasPreviousPage startCursor }}
            nodes {{
              digest
              sender {{ address }}
              kind {{
                __typename
                ... on ProgrammableTransaction {{
                  commands(first: 50) {{
                    nodes {{
                      __typename
                      ... on MoveCallCommand {{
                        function {{
                          name
                          module {{
                            name
                            package {{ address version }}
                          }}
                        }}
                      }}
                    }}
                  }}
                }}
                ... on ProgrammableSystemTransaction {{
                  commands(first: 50) {{
                    nodes {{
                      __typename
                      ... on MoveCallCommand {{
                        function {{
                          name
                          module {{
                            name
                            package {{ address version }}
                          }}
                        }}
                      }}
                    }}
                  }}
                }}
              }}
              effects {{ timestamp status checkpoint {{ sequenceNumber }} }}
            }}
          }}
        }}
        """
        out: List[Dict[str, Any]] = []
        before = None
        page_index = 0
        while len(out) < tx_limit:
            want = min(page_size, tx_limit - len(out))
            conn = self.query(q, {"object": object_id, "last": want, "before": before})["transactions"]
            nodes = conn.get("nodes") or []
            if not nodes:
                break
            page_out: List[Dict[str, Any]] = []
            for tx in nodes:
                calls = []
                kind = tx.get("kind") or {}
                tx_conn = kind.get("commands") or {}
                for cmd in tx_conn.get("nodes") or []:
                    if cmd.get("__typename") != "MoveCallCommand":
                        continue
                    fn = cmd.get("function") or {}
                    module = fn.get("module") or {}
                    pkg_obj = module.get("package") or {}
                    pkg = norm_id(pkg_obj.get("address"))
                    if pkg in package_ids:
                        calls.append(
                            {
                                "package_id": pkg,
                                "package_version": int(pkg_obj.get("version")) if pkg_obj.get("version") is not None else None,
                                "module": module.get("name"),
                                "function": fn.get("name"),
                            }
                        )
                if calls:
                    effects = tx.get("effects") or {}
                    checkpoint = effects.get("checkpoint") or {}
                    out.append(
                        {
                            "digest": tx.get("digest"),
                            "object_id": object_id,
                            "timestamp": effects.get("timestamp"),
                            "checkpoint": int(checkpoint.get("sequenceNumber")) if checkpoint.get("sequenceNumber") is not None else None,
                            "sender": (tx.get("sender") or {}).get("address"),
                            "calls": calls,
                            "matched_by_filter": filter_field,
                        }
                    )
                    page_out.append(out[-1])
            pi = conn.get("pageInfo") or {}
            page_index += 1
            if on_page:
                on_page(
                    page_out,
                    {
                        "object_id": object_id,
                        "filter_field": filter_field,
                        "page_index": page_index,
                        "requested_limit": tx_limit,
                        "collected_count_for_object": len(out),
                        "page_tx_count": len(page_out),
                        "has_previous_page": bool(pi.get("hasPreviousPage")),
                        "next_before": pi.get("startCursor"),
                    },
                )
            if not pi.get("hasPreviousPage"):
                break
            before = pi.get("startCursor")
        return out


class SuiJsonRpc(HttpJsonMixin):
    def __init__(self, endpoint: str = DEFAULT_RPC_ENDPOINT, timeout: int = 30, retries: int = 3, debug: bool = False):
        self.endpoint = endpoint
        self.timeout = timeout
        self.retries = retries
        self.debug = debug
        self._request_id = 0

    def call(self, method: str, params: Sequence[Any]) -> Any:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "sui-stale-package-scan/0.1",
        }
        last_error: Optional[Exception] = None
        for attempt in range(1, self.retries + 1):
            self._request_id += 1
            payload = {"jsonrpc": "2.0", "id": self._request_id, "method": method, "params": list(params)}
            try:
                data = self._post_json(self.endpoint, payload, headers)
                if data.get("error"):
                    raise JsonRpcError(json.dumps(data["error"], ensure_ascii=False))
                return data.get("result")
            except (urllib.error.URLError, TimeoutError, OSError, JsonRpcError, json.JSONDecodeError) as exc:
                last_error = exc
                if self.debug:
                    print(f"[debug] RPC {method} attempt {attempt}/{self.retries} failed: {exc}", file=sys.stderr)
                if isinstance(exc, JsonRpcError):
                    raise
                if attempt < self.retries:
                    time.sleep(0.7 * attempt)
        raise JsonRpcError(f"RPC {method} failed after {self.retries} attempts: {last_error}")

    def get_chain_identifier(self) -> str:
        return str(self.call("sui_getChainIdentifier", []))

    def get_normalized_modules(self, package_id: str) -> Dict[str, Any]:
        return self.call("sui_getNormalizedMoveModulesByPackage", [package_id])

    def get_object(self, object_id: str) -> Dict[str, Any]:
        return self.call(
            "sui_getObject",
            [
                object_id,
                {
                    "showType": True,
                    "showOwner": True,
                    "showPreviousTransaction": True,
                    "showContent": True,
                    "showBcs": False,
                    "showStorageRebate": True,
                    "showDisplay": False,
                },
            ],
        )

    def get_dynamic_fields(self, parent_object_id: str, cursor: Optional[str] = None, limit: int = 50) -> Dict[str, Any]:
        return self.call("suix_getDynamicFields", [parent_object_id, cursor, limit])

    def get_coin_metadata(self, coin_type: str) -> Optional[Dict[str, Any]]:
        try:
            return self.call("suix_getCoinMetadata", [coin_type])
        except JsonRpcError:
            return None
