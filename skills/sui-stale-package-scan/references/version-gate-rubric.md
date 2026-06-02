# Version / Package Gate Rubric

- `SAFE`
  - 修改候选核心对象
  - 且命中完整 version gate，或完整 package gate
- `WEAK`
  - 命中部分信号，但链路不完整
- `MISSING`
  - 明显修改核心对象，但看不到有效 version/package gate
- `UNKNOWN`
  - 不能稳定判断，或函数本身没有明显写路径
