---
name: sui-stale-package-scan
description: Scan Sui protocol package families for stale package and stale cap risk, including package lineage, version/package gate heuristics, shared and owned object discovery, dynamic field recursion, TVL-priority balance snapshots, and old-version attack paths. Use when the user wants a Sui stale package audit, old package reachability analysis, dynamic-field asset tracing, or prioritized exploit-path reporting.
---

# Sui Stale Package Scan

用途：调用已安装的 `sui-stale-package-scan` CLI，对 Sui 协议做 stale package / stale cap / dynamic field / version gate / TVL 优先级扫描，并结合 `high_priority_hits`、`interactions.partial.json` 与新版 TVL adapter 字段输出可复核的高风险结论。

## 何时使用

当用户要：
- 扫描某个 Sui package family 的旧版本残留风险
- 判断旧 package / 旧 cap 是否还能触达新 shared object
- 追踪 dynamic field 挂载资产
- 优先看高 TVL、高动态字段密度对象
- 生成面向审计/攻防的攻击路径摘要

## 工作流

1. 先跑 CLI：
   - `lineage`
   - `extract`
   - `recognize`
   - `search`
   - `interactions`
   - 或直接 `scan`
2. 只重点复核：
   - `review_needed=true`
   - `vulnerability_risk in [HIGH, CRITICAL]`
   - `high_priority_hits`
   - `report.top_findings`
   - `tvl_priority.band in [high, critical]`
   - `finding_kind in [static_high_risk_hit, live_old_type_acceptance]`
3. 输出时优先总结：
   - 哪个旧版本/旧 cap 还活着
   - 触达了哪些高价值 shared object
   - gate 是 `SAFE / WEAK / MISSING / UNKNOWN` 哪一种
   - 攻击路径与优先级
   - endpoint 实际使用情况与 fallback 行为
   - 若 `interactions` 未完成，明确引用 `interactions.partial.json` 中的 `progress` / `last_error`
4. 不复述整份 JSON；只抽关键证据。

## 结果解读重点

- `search.high_priority_hits`
  - 这是第一优先级证据池。
  - 即使 `interactions.attack_paths` 为空，也要检查这里是否已有 `MISSING/WEAK + HIGH/CRITICAL` 的 live object。
- `report.top_findings`
  - 新版会直接提升高风险静态命中，常见 `finding_kind`：
    - `static_high_risk_hit`
    - `live_old_type_acceptance`
- `search.results[].tvl_priority`
  - 新版不只看 `score/band`，还要看：
    - `proxy_balance_score`
    - `adapter_bonus`
    - `score_cap`
  - `proxy_balance_score` 代表代理资产/嵌套资产贡献。
  - `adapter_bonus` 代表结构性高价值信号。
  - `score_cap` 代表该类对象的分层上限；不要把所有 `high`/`critical` 都理解成“直接持有同等级资产”。
- `search.results[].tvl_adapter`
  - 用来解释为什么 manager / vault / pool 被抬高优先级。
- `interactions.partial.json`
  - 当 GraphQL endpoint 不稳定、bootstrap/introspection 失败、或长扫描中断时，优先读取：
    - `graphql.requested_endpoint`
    - `graphql.active_endpoint`
    - `graphql.attempted_endpoints`
    - `progress.phase`
    - `progress.current_step`
    - `progress.last_error`

## Endpoint / 运行策略

- 如果用户显式指定 `--graphql-endpoint`，优先建议配合 `--no-fallback`，避免结果不可复现。
- 需要观察长任务执行状态时，加 `--progress`。
- 当要解释 owner 丢失、交易抓取失败、或 endpoint 行为不一致时，必须引用 artifact 里的 runtime metadata，而不是猜测。

## 推荐命令

全流程：

```bash
sui-stale-package-scan scan <PACKAGE_ID> --output-dir artifacts --print --format pretty --progress
```

拆阶段：

```bash
sui-stale-package-scan lineage <PACKAGE_ID> --output-dir artifacts
sui-stale-package-scan extract --output-dir artifacts
sui-stale-package-scan recognize --output-dir artifacts
sui-stale-package-scan search --output-dir artifacts
sui-stale-package-scan interactions --output-dir artifacts --progress
```

显式 endpoint、禁用 fallback：

```bash
sui-stale-package-scan scan <PACKAGE_ID> \
  --graphql-endpoint <GRAPHQL_URL> \
  --rpc-endpoint <RPC_URL> \
  --no-fallback \
  --progress \
  --output-dir artifacts
```

只看高优先结果时，优先检查这些 artifact：

```text
artifacts/search.json
artifacts/interactions.json
artifacts/interactions.partial.json
artifacts/report.json
```

## 参考文件

- `references/taxonomy.md`
- `references/version-gate-rubric.md`
- `references/dynamic-fields.md`
- `references/value-priority.md`
- `references/report-shape.md`
