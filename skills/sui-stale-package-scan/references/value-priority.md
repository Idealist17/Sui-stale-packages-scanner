# Value Priority

第一版 TVL 口径：
- 原始余额快照优先
- USD 估值可选增强

排序依据：
1. `balance_snapshot_score`
2. 动态字段资产密度 bonus
3. `tvl_priority.band`

无价格源时，不阻塞扫描。
