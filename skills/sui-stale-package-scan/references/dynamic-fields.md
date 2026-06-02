# Dynamic Fields

策略：按需递归。

- 默认先查一层
- 若子项仍是 `MoveObject`，且名称/类型命中：
  - `balance`
  - `vault`
  - `reserve`
  - `coin`
  - `liquidity`
  - `position`
- 或父对象分类为 `pool / vault / reserve`
- 则继续递归
- 默认最大深度：`3`
- 使用 `visited` 防循环
