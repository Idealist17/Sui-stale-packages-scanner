from __future__ import annotations

import unittest

from sui_stale_package_scan.clients import GraphQLError, SuiGraphQL
from sui_stale_package_scan.heuristics import (
    assess_gate_status,
    build_tvl_priority,
    categorize_struct,
    traverse_dynamic_fields,
    walk_balance_snapshot,
)
from sui_stale_package_scan.pipeline import (
    PackageCache,
    _analyze_tvl_adapter,
    _merge_adapter_balance_snapshot,
    build_report,
    extract_package_facts,
    normalize_rpc_owner,
    run_interactions,
)
from sui_stale_package_scan.utils import read_json


class FakeDynamicClient:
    def __init__(self, pages):
        self.pages = pages

    def get_dynamic_fields(self, parent_object_id, cursor=None, limit=50):
        return self.pages.get(parent_object_id, {"data": [], "hasNextPage": False, "nextCursor": None})


class FakeRpc:
    def __init__(self):
        self.normalized_calls = 0
        self.object_calls = 0

    def get_normalized_modules(self, package_id):
        self.normalized_calls += 1
        return {
            "pool": {
                "structs": {
                    "Pool": {
                        "abilities": {"abilities": ["Key"]},
                        "fields": [
                            {"name": "id", "type": {"Struct": {"address": "0x2", "module": "object", "name": "UID", "typeArguments": []}}},
                            {"name": "balance", "type": {"Struct": {"address": "0x2", "module": "balance", "name": "Balance", "typeArguments": ["U64"]}}},
                            {"name": "version", "type": "U64"},
                        ],
                    }
                },
                "exposedFunctions": {
                    "mutate_pool": {
                        "visibility": "Public",
                        "isEntry": True,
                        "parameters": [{"MutableReference": {"Struct": {"address": package_id, "module": "pool", "name": "Pool", "typeArguments": []}}}],
                        "return": [],
                    }
                },
            }
        }

    def get_object(self, object_id):
        self.object_calls += 1
        return {
            "data": {
                "content": {
                    "dataType": "package",
                    "disassembled": {
                        "pool": "module x.pool {\npublic mutate_pool(pool: &mut Pool) {\n  0: ImmBorrowField[1](Pool.version: u64)\n  1: ReadRef\n  2: LdU64(8)\n  3: Eq\n  4: BrFalse(6)\n  5: Branch(8)\n  6: Abort\n}\n}",
                    },
                }
            }
        }


class FailingGraphQL:
    endpoint = "https://example.invalid/graphql"
    requested_endpoint = "https://example.invalid/graphql"

    def runtime_info(self):
        return {
            "requested_endpoint": self.requested_endpoint,
            "active_endpoint": self.endpoint,
            "fallback_enabled": False,
            "fallback_candidates": [],
            "attempted_endpoints": [self.endpoint],
        }

    def get_tx_filter_fields(self):
        raise GraphQLError("bootstrap introspection failed")


class FakeAdapterRpc:
    def __init__(self):
        self.objects = {
            "0xpool": {
                "data": {
                    "owner": {"Shared": {"initial_shared_version": 1}},
                    "content": {
                        "dataType": "moveObject",
                        "type": "0xpoolpkg::pool::Pool<0xcoin::A, 0xcoin::B>",
                        "fields": {
                            "coin_a": "2548965379837849",
                            "coin_b": "1382583384745031",
                            "liquidity": "3159276670146099550",
                            "position_manager": {"fields": {"positions": {"fields": {"size": "110059"}}}},
                            "rewarder_manager": {"fields": {"rewarders": [{"fields": {"reward_coin": "SUI"}}]}},
                            "tick_manager": {"fields": {"ticks": {"fields": {"size": "388"}}}},
                        },
                    },
                }
            },
            "0xfield1": {
                "data": {
                    "owner": {"ObjectOwner": "0xmap"},
                    "content": {
                        "dataType": "moveObject",
                        "type": "0x2::dynamic_field::Field<0x2::object::ID, 0x2::object::ID>",
                        "fields": {"name": "0xvault1", "value": "0xpool"},
                    },
                }
            },
            "0xharvest1": {
                "data": {
                    "owner": {"ObjectOwner": "0xbag"},
                    "content": {
                        "dataType": "moveObject",
                        "type": "0x2::dynamic_field::Field<0x1::string::String, 0x2::balance::Balance<0x2::sui::SUI>>",
                        "fields": {"name": "0x2::sui::SUI", "value": "201699238"},
                    },
                }
            },
        }
        self.dynamic_fields = {
            "0xmap": {
                "data": [
                    {
                        "name": {"type": "0x2::object::ID", "value": "0xvault1"},
                        "objectType": "0x2::object::ID",
                        "objectId": "0xfield1",
                    }
                ],
                "hasNextPage": False,
                "nextCursor": None,
            },
            "0xbag": {
                "data": [
                    {
                        "name": {"type": "0x1::string::String", "value": "0x2::sui::SUI"},
                        "objectType": "0x2::balance::Balance<0x2::sui::SUI>",
                        "objectId": "0xharvest1",
                    }
                ],
                "hasNextPage": False,
                "nextCursor": None,
            },
        }

    def get_object(self, object_id):
        return self.objects[object_id]

    def get_dynamic_fields(self, parent_object_id, cursor=None, limit=50):
        return self.dynamic_fields.get(parent_object_id, {"data": [], "hasNextPage": False, "nextCursor": None})


class HeuristicTests(unittest.TestCase):
    def test_assess_gate_status_distinguishes_safe_weak_missing(self):
        safe = {
            "writes_candidate_object_signals": True,
            "version_gate_signals": {"reads_version": True, "has_compare": True, "has_assert": True},
            "package_gate_signals": {"identity_hint": False, "has_compare": False, "has_assert": False},
            "assert_like_signals": {"has_assert_like": True, "has_compare_like": True},
        }
        weak = {
            "writes_candidate_object_signals": True,
            "version_gate_signals": {"reads_version": True, "has_compare": False, "has_assert": False},
            "package_gate_signals": {"identity_hint": False, "has_compare": False, "has_assert": False, "has_hardcoded_literal": False},
            "assert_like_signals": {"has_assert_like": False, "has_compare_like": True},
        }
        missing = {
            "writes_candidate_object_signals": True,
            "version_gate_signals": {"reads_version": False, "has_compare": False, "has_assert": False},
            "package_gate_signals": {"identity_hint": False, "has_compare": False, "has_assert": False, "has_hardcoded_literal": False},
            "assert_like_signals": {"has_assert_like": False, "has_compare_like": False},
        }
        package_safe = {
            "writes_candidate_object_signals": True,
            "version_gate_signals": {"reads_version": False, "has_compare": False, "has_assert": False},
            "package_gate_signals": {"identity_hint": True, "has_compare": True, "has_assert": True, "has_hardcoded_literal": True},
            "assert_like_signals": {"has_assert_like": True, "has_compare_like": True},
        }

        self.assertEqual(assess_gate_status(safe), "SAFE")
        self.assertEqual(assess_gate_status(package_safe), "SAFE")
        self.assertEqual(assess_gate_status(weak), "WEAK")
        self.assertEqual(assess_gate_status(missing), "MISSING")

    def test_categorize_struct_sets_search_flags_and_risk(self):
        struct_fact = {
            "type_tag": "0x1::pool::Pool",
            "module": "pool",
            "struct": "Pool",
            "fields": [{"name": "balance", "type": "0x2::balance::Balance<0x2::sui::SUI>"}],
            "has_uid": True,
            "has_balance_like_fields": True,
            "has_coin_like_fields": True,
            "has_dynamic_field_anchor_hint": True,
        }
        function_facts = [{"writes_candidate_object_signals": True, "gate_status": "MISSING"}]
        verdict = categorize_struct(struct_fact, function_facts)
        self.assertEqual(verdict["category"], "pool")
        self.assertTrue(verdict["search_shared"])
        self.assertFalse(verdict["search_owned"])
        self.assertEqual(verdict["priority"], "critical")
        self.assertEqual(verdict["version_gate_status"], "MISSING")
        self.assertEqual(verdict["vulnerability_risk"], "CRITICAL")

    def test_traverse_dynamic_fields_recurses_and_avoids_cycles(self):
        client = FakeDynamicClient(
            {
                "0xroot": {
                    "data": [
                        {
                            "objectId": "0xchild1",
                            "objectType": "MoveObject",
                            "name": {"type": "0x2::string::String", "value": "balance_bucket"},
                        }
                    ],
                    "hasNextPage": False,
                    "nextCursor": None,
                },
                "0xchild1": {
                    "data": [
                        {
                            "objectId": "0xroot",
                            "objectType": "MoveObject",
                            "name": {"type": "0x2::string::String", "value": "loop_back"},
                        }
                    ],
                    "hasNextPage": False,
                    "nextCursor": None,
                },
            }
        )
        summary, children = traverse_dynamic_fields(client, "0xroot", "pool", max_depth=3)
        self.assertEqual(summary["child_count"], 1)
        self.assertIn("balance", summary["asset_container_hints_from_dynamic_fields"])
        self.assertTrue(any(item["object_id"] == "0xchild1" for item in children))
        self.assertTrue(any(item.get("nested_summary", {}).get("cycle_detected") for item in children if item["object_id"] == "0xchild1"))

    def test_walk_balance_snapshot_and_tvl_priority_support_dynamic_sources(self):
        snapshot = walk_balance_snapshot(
            {
                "root": {
                    "type": "0xabc::vault::Vault",
                    "fields": {
                        "coin": {
                            "type": "0x2::coin::Coin<0x2::sui::SUI>",
                            "fields": {"balance": "1000000000"},
                        }
                    },
                },
                "dynamic_fields": [
                    {
                        "dynamic_object_fields": {
                            "type": "0x2::balance::Balance<0x2::usdc::USDC>",
                            "fields": {"value": "5000000"},
                        }
                    }
                ],
            }
        )
        tvl = build_tvl_priority(snapshot, {"asset_container_hints_from_dynamic_fields": ["balance", "coin"]})
        self.assertEqual(snapshot["coin_count"], 1)
        self.assertEqual(snapshot["balance_count"], 1)
        self.assertEqual(snapshot["totals_by_asset"]["0x2::coin::Coin<0x2::sui::SUI>"], "1000000000")
        self.assertEqual(snapshot["totals_by_asset"]["0x2::balance::Balance<0x2::usdc::USDC>"], "5000000")
        self.assertGreater(tvl["score"], snapshot["balance_snapshot_score"])
        self.assertIn(tvl["band"], {"high", "critical"})


class PipelineTests(unittest.TestCase):
    def test_extract_package_facts_uses_cache(self):
        tmp = self._testMethodName
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory(prefix=tmp) as root:
            cache = PackageCache(Path(root) / "cache")
            rpc = FakeRpc()
            package_version = {"package_id": "0xabc", "version": 8}

            first = extract_package_facts(rpc, "mainnet", package_version, cache, refresh_cache=False)
            second = extract_package_facts(rpc, "mainnet", package_version, cache, refresh_cache=False)

            self.assertFalse(first["cache_hit"])
            self.assertTrue(second["cache_hit"])
            self.assertEqual(rpc.normalized_calls, 1)
            self.assertEqual(rpc.object_calls, 1)
            self.assertTrue(first["struct_facts"][0]["has_uid"])
            self.assertEqual(first["function_facts"][0]["gate_status"], "SAFE")

    def test_normalize_rpc_owner_preserves_address_owner_and_shared(self):
        shared = normalize_rpc_owner({"Shared": {"initial_shared_version": 7}})
        address_owner = normalize_rpc_owner({"AddressOwner": "0x123"})
        object_owner = normalize_rpc_owner({"ObjectOwner": "0x456"})

        self.assertEqual(shared["owner_kind"], "Shared")
        self.assertEqual(shared["initial_shared_version"], 7)
        self.assertEqual(address_owner["owner_kind"], "AddressOwner")
        self.assertTrue(address_owner["owner_address"].endswith("0123"))
        self.assertEqual(object_owner["owner_kind"], "ObjectOwner")
        self.assertTrue(object_owner["owner_object_id"].endswith("0456"))

    def test_graphql_runtime_info_respects_no_fallback(self):
        client = SuiGraphQL("https://example.invalid/graphql", allow_fallback=False)
        info = client.runtime_info()
        self.assertEqual(info["requested_endpoint"], "https://example.invalid/graphql")
        self.assertEqual(info["fallback_candidates"], [])
        self.assertFalse(info["fallback_enabled"])

    def test_report_infers_finding_from_live_old_type_acceptance(self):
        lineage = {
            "original_package_id": "0xoldpkg",
            "latest_package_id": "0xnewpkg",
            "latest_version": 8,
            "package_versions": [
                {"package_id": "0xoldpkg", "version": 7},
                {"package_id": "0xnewpkg", "version": 8},
            ],
            "graphql": {},
            "rpc": {},
        }
        recognize = {
            "recognized_types": [
                {
                    "type_tag": "0xoldpkg::pool::Pool",
                    "category": "pool",
                    "review_needed": False,
                    "vulnerability_risk": "CRITICAL",
                    "priority": "critical",
                    "version_gate_status": "MISSING",
                }
            ]
        }
        search = {
            "shared_objects": [
                {
                    "object_id": "0xpool1",
                    "type_tag": "0xoldpkg::pool::Pool",
                    "version_gate_status": "MISSING",
                    "defining_version": 7,
                    "tvl_priority": {"score": 88, "band": "critical"},
                }
            ],
            "owned_objects": [],
            "results": [],
            "warnings": [],
        }
        interactions = {
            "attack_paths": [],
            "warnings": [],
            "graphql": {},
            "rpc": {},
            "live_old_type_acceptance": [
                {
                    "object_id": "0xpool1",
                    "type_tag": "0xoldpkg::pool::Pool",
                    "old_package_ids": ["0xoldpkg"],
                    "latest_package_ids": ["0xnewpkg"],
                    "version_gate_status": "MISSING",
                }
            ],
        }
        report = build_report(lineage, recognize, search, interactions)
        self.assertEqual(report["summary"]["top_finding_count"], 1)
        self.assertEqual(report["top_findings"][0]["finding_kind"], "live_old_type_acceptance")
        self.assertEqual(report["top_findings"][0]["vulnerability_risk"], "CRITICAL")

    def test_report_promotes_static_high_risk_hits_without_interactions(self):
        lineage = {
            "original_package_id": "0xd345",
            "latest_package_id": "0xd346",
            "latest_version": 15,
            "package_versions": [
                {"package_id": "0xd345", "version": 1},
                {"package_id": "0xd346", "version": 15},
            ],
            "graphql": {},
            "rpc": {},
        }
        recognize = {
            "recognized_types": [
                {
                    "type_tag": "0xd345::vaults::VaultsManager",
                    "category": "pool",
                    "review_needed": False,
                    "vulnerability_risk": "CRITICAL",
                    "priority": "critical",
                    "version_gate_status": "MISSING",
                },
                {
                    "type_tag": "0xd345::vaults::AdminCap",
                    "category": "admin_cap",
                    "review_needed": False,
                    "vulnerability_risk": "HIGH",
                    "priority": "high",
                    "version_gate_status": "MISSING",
                },
            ]
        }
        search = {
            "shared_objects": [
                {
                    "object_id": "0xmgr",
                    "type_tag": "0xd345::vaults::VaultsManager",
                    "version_gate_status": "MISSING",
                    "defining_version": 1,
                    "tvl_priority": {"score": 0, "band": "low"},
                }
            ],
            "owned_objects": [
                {
                    "object_id": "0xcap",
                    "type_tag": "0xd345::vaults::AdminCap",
                    "version_gate_status": "MISSING",
                    "defining_version": 1,
                    "tvl_priority": {"score": 0, "band": "low"},
                }
            ],
            "high_priority_hits": [
                {
                    "object_id": "0xmgr",
                    "type_tag": "0xd345::vaults::VaultsManager",
                    "category": "pool",
                    "priority": "critical",
                    "vulnerability_risk": "CRITICAL",
                    "version_gate_status": "MISSING",
                    "owner_kind": "Shared",
                    "owner_address": None,
                    "defining_version": 1,
                    "tvl_priority": {"score": 0, "band": "low"},
                },
                {
                    "object_id": "0xcap",
                    "type_tag": "0xd345::vaults::AdminCap",
                    "category": "admin_cap",
                    "priority": "high",
                    "vulnerability_risk": "HIGH",
                    "version_gate_status": "MISSING",
                    "owner_kind": "AddressOwner",
                    "owner_address": "0xabc",
                    "defining_version": 1,
                    "tvl_priority": {"score": 0, "band": "low"},
                },
            ],
            "results": [],
            "warnings": [],
        }
        interactions = {
            "attack_paths": [],
            "warnings": [],
            "graphql": {},
            "rpc": {},
            "live_old_type_acceptance": [],
        }
        report = build_report(lineage, recognize, search, interactions)
        self.assertEqual(report["summary"]["top_finding_count"], 2)
        self.assertEqual(report["top_findings"][0]["finding_kind"], "static_high_risk_hit")
        self.assertEqual({item["object_id"] for item in report["top_findings"]}, {"0xmgr", "0xcap"})

    def test_tvl_adapter_promotes_manager_and_vault_embedded_assets(self):
        rpc = FakeAdapterRpc()
        manager_content = {
            "type": "0xd345::vaults::VaultsManager",
            "fields": {
                "vault_to_pool_maps": {"fields": {"id": {"id": "0xmap"}, "size": "1"}},
                "price_oracles": {"fields": {"id": {"id": "0xoracle"}, "size": "7"}},
                "acl": {"fields": {"permissions": {"fields": {"id": {"id": "0xacl"}, "size": "6"}}}},
            },
        }
        vault_content = {
            "type": "0xd345::vaults::Vault<0xlp::LP>",
            "fields": {
                "positions": [
                    {
                        "type": "0xwrap::pool::WrappedPositionNFT",
                        "fields": {
                            "clmm_postion": {
                                "type": "0xpoolpkg::position::Position",
                                "fields": {
                                    "pool": "0xpool",
                                    "liquidity": "2577509674083567427",
                                    "coin_type_a": "HASUI",
                                    "coin_type_b": "SUI",
                                    "tick_lower_index": 724,
                                    "tick_upper_index": 750,
                                },
                            }
                        },
                    }
                ],
                "lp_token_treasury": {
                    "fields": {
                        "total_supply": {
                            "type": "0x2::balance::Supply<0xlp::LP>",
                            "fields": {"value": "391168425628100216"},
                        }
                    }
                },
                "harvest_assets": {"fields": {"id": {"id": "0xbag"}, "size": "1"}},
            },
        }
        manager_recognized = {"category": "pool", "type_tag": "0xd345::vaults::VaultsManager"}
        vault_recognized = {"category": "pool", "type_tag": "0xd345::vaults::Vault<0xlp::LP>"}
        pool_content = rpc.objects["0xpool"]["data"]["content"]
        pool_recognized = {"category": "pool", "type_tag": "0xpoolpkg::pool::Pool<0xcoin::A, 0xcoin::B>"}
        manager_adapter = _analyze_tvl_adapter(rpc, "0xmgr", manager_content, manager_recognized)
        vault_adapter = _analyze_tvl_adapter(rpc, "0xvault", vault_content, vault_recognized)
        pool_adapter = _analyze_tvl_adapter(rpc, "0xpool", pool_content, pool_recognized)

        self.assertGreater(manager_adapter["bonus_score"], 0)
        self.assertTrue(any(signal.startswith("manager:vault_to_pool_maps") for signal in manager_adapter["signals"]))
        self.assertTrue(manager_adapter["downstream_mappings"])
        self.assertLess(manager_adapter["score_cap"], vault_adapter["score_cap"])

        manager_snapshot = _merge_adapter_balance_snapshot(
            {"coin_count": 0, "coins": [], "balance_count": 0, "balances": [], "totals_by_asset": {}, "balance_snapshot_score": 0},
            manager_adapter,
        )
        merged_snapshot = _merge_adapter_balance_snapshot(
            {"coin_count": 0, "coins": [], "balance_count": 0, "balances": [], "totals_by_asset": {}, "balance_snapshot_score": 0},
            vault_adapter,
        )
        pool_snapshot = _merge_adapter_balance_snapshot(
            {"coin_count": 0, "coins": [], "balance_count": 0, "balances": [], "totals_by_asset": {}, "balance_snapshot_score": 0},
            pool_adapter,
        )
        manager_tvl = build_tvl_priority(manager_snapshot, None, manager_adapter)
        tvl = build_tvl_priority(merged_snapshot, None, vault_adapter)
        pool_tvl = build_tvl_priority(pool_snapshot, None, pool_adapter)
        self.assertGreater(vault_adapter["bonus_score"], 0)
        self.assertTrue(any(signal.startswith("vault:positions") for signal in vault_adapter["signals"]))
        self.assertIn("0x2::balance::Balance<0x2::sui::SUI>", merged_snapshot["totals_by_asset"])
        self.assertGreaterEqual(tvl["adapter_bonus"], 1)
        self.assertIn(manager_tvl["band"], {"medium", "high", "critical"})
        self.assertIn(tvl["band"], {"high", "critical"})
        self.assertIn(pool_tvl["band"], {"medium", "high", "critical"})
        self.assertLess(manager_tvl["score"], 100)
        self.assertLess(tvl["score"], 100)
        self.assertLess(pool_tvl["score"], 100)
        self.assertGreater(tvl["score"], manager_tvl["score"])
        self.assertGreater(pool_tvl["score"], manager_tvl["score"])

    def test_run_interactions_writes_partial_before_tx_loop_failures(self):
        import tempfile
        from pathlib import Path

        lineage = {
            "chain_id": "mainnet",
            "latest_version": 8,
            "latest_package_id": "0xnewpkg",
            "original_package_id": "0xoldpkg",
            "package_versions": [{"package_id": "0xnewpkg", "version": 8}],
            "graphql": {},
            "rpc": {},
            "graphql_endpoint": "https://example.invalid/graphql",
            "rpc_endpoint": "https://rpc.invalid",
        }
        recognize = {"recognized_types": []}
        search = {
            "shared_objects": [{"object_id": "0xpool1", "type_tag": "0xnewpkg::pool::Pool", "defining_version": 8}],
            "owned_objects": [],
            "results": [],
        }
        with tempfile.TemporaryDirectory(prefix="partial-fail-") as root:
            checkpoint = Path(root) / "interactions.partial.json"
            with self.assertRaises(GraphQLError):
                run_interactions(
                    FailingGraphQL(),
                    lineage,
                    recognize,
                    search,
                    checkpoint_path=checkpoint,
                )
            self.assertTrue(checkpoint.exists())
            partial = read_json(checkpoint)
            self.assertTrue(partial["partial"])
            self.assertEqual(partial["progress"]["phase"], "bootstrap")
            self.assertEqual(partial["progress"]["status"], "failed")
            self.assertIn("bootstrap introspection failed", partial["progress"]["last_error"])


if __name__ == "__main__":
    unittest.main()
