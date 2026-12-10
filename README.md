# SRv6 Policy Failover Validator

纯 Python 标准库实现的 **SRv6 代次交接安全参考模型 + 确定性验收器**。它复现并验证
“SRv6 头端同时替换 segment list、TE policy、locator binding，期间两个控制域分区；
两侧发布不同 policy 代次；已撤销 SID 被另一业务复用；旧 binding 在会话恢复后重现；
新旧 SID 拼接造成环/黑洞；旧 TE policy 误选复用 SID；跨租户路径状态混用”的完整故障链。

> **模拟声明**：所有 SID、IPv6 段、TE 策略、locator binding、控制消息、路径缓存、
> 流量包数和内存计数都是进程内确定性模型，不连接真实路由器、不发送 SRv6 报文、
> 不执行设备配置。它用于协议设计、回归测试和 SLO 验收，不能直接控制现网。

## 一分钟运行

```bash
# 29 个 unittest：有界容器、代次围栏、SID 复用、故障计数、CLI 和多 seed 战役
python3 -m unittest discover -s tests -v

# 安全参考平面：中文报告 + 12 项门禁
python3 -m srv6_generation_validator run --mode safe --seed 7

# 朴素无围栏平面：复现环、黑洞、跨租户和多代次并存
python3 -m srv6_generation_validator run --mode legacy --seed 7

# 三 seed 完整验收，写 artifacts/ 报告
python3 validate.py acceptance --seeds 7,42,101 --fail-on-failure

# 一键编译、测试、验收和 demo 冒烟
./run_checks.sh
```

JSON 输出示例：

```bash
python3 -m srv6_generation_validator run --mode safe --seed 7 --json \
  --output artifacts/srv6-safe-report.json
python3 -m srv6_generation_validator validate --seed 7 --strict
```

## 验收结果（seed 7）

安全平面 `run --mode safe`：

- 12/12 门禁通过，`report.ok=true`，两次复放 `report_digest` 相同。
- 5 秒切换窗口：提供 `281,200` 包，丢失 `0`，丢包率 `0.0000%`，满足严格 `< 0.05%`。
- 首次扰动 `1000ms`，分区恢复 `3200ms`，唯一代次收敛 `3500ms`，延迟 `2500ms`，
  满足 `<= 5000ms`；三 seed 矩阵最大延迟 `3200ms`。
- 原有正常流基线 `50,000 pps`，收敛后仍为 `50,000 pps`，吞吐比 `100%`
  （门禁 `>= 75%`）。
- 未受影响前缀 `10.0.3.0/24` / `flow-c-stable` 路径签名不变、零丢失。
- 分区 East 分支被隔离 `1` 次，旧 binding replay 被代次/tombstone 围栏拒绝 `1` 次。
- 四类内存容器峰值均低于硬上限，`rejected=0`。

朴素对照平面 `run --mode legacy`：

- 全周期 `400,800` 包中丢失 `203,000`：转发环 `98,000`、黑洞 `54,000`、
  跨租户误投 `51,000`，正常送达 `197,800`。
- 5 秒窗口丢包率 `55.1209%`，收敛后正常流吞吐比 `20%`，最终 scope-a 同时存在
  `gen-a-1`、`gen-a-2-east` 和 mixed stitch 路由。
- 验收器的 `legacy_pathologies_detected()` 确认多代次、跨代拼接、撤销/复用 SID、
  环/黑洞、跨租户混用和 SLA 违约全部被检出。

完整机器可读结果见：

- `artifacts/srv6-generation-acceptance.json`
- `artifacts/srv6-policy-report.json`
- `docs/DESIGN.md`

## 核心保证

- **一个目的地/业务一个完整代次**：`GenerationBundle` 将 segment list、TE policy、
  locator binding、forwarding intent 绑定到同一个 `generation_id`，并校验交叉引用。
- **禁止跨代拼接**：活动路由只能从一个 active bundle 构造；验收器扫描每个窗口的
  route component generation 和最后时间片全部路由。
- **撤销含义不复活**：SID 数值可复用，但旧 `meaning_id` 进入 tombstone 历史；旧 replay
  受单调代次、dedup key 和 SID 台账三重拒绝。
- **复用 SID 不被旧 policy 选中**：旧 `(SID, meaning)` 与当前 incarnation/租户不一致时，
  转发判定为跨租户误用；安全平面不会激活旧 TE policy。
- **分区恢复后唯一收敛**：权威 West 完整代次先原子提交，East 分支进入 bounded
  quarantine；恢复后发布更高序列的 canonical G3，所有 scope 收敛到唯一代次。
- **数据面缺陷可计数**：拓扑 BFS、SRv6 段处理、DT4 租户/前缀匹配、内层路由环检测
  和黑洞判定均为确定性逻辑，包数按窗口精确核算。
- **内存有真实上限**：控制消息队列、路径 LRU 缓存、pending binding 表和 policy state
  表同时限制条目数与规范字节数；溢出分别硬拒绝或 LRU/最旧驱逐，并记录峰值和拒绝数。

## 代码结构

```text
srv6_generation_validator/
  model.py        # 领域模型、枚举、SLA/资源阈值、RunReport
  hashing.py       # 规范 JSON 与 SHA-256 摘要
  errors.py        # 资源/代次/场景异常
  bounded.py       # BoundedMap/BoundedCache/BoundedQueue/ResourceManager
  scenario.py     # 故障拓扑、SID、三个 A 代次、B/C 流和时间线工厂
  forwarding.py    # SidRegistry、Topology、DataPlane、ForwardingSimulator
  controller.py    # SafeController 代次围栏；LegacyController 朴素 last-writer 对照
  verifier.py      # SRV6-01..12 门禁与负对照病理证据
  engine.py        # 50ms 离散窗口、事件应用、流量/SLA/报告汇总
  acceptance.py    # 多 seed 战役、确定性复放、JSON 报告落盘
  report.py        # 中文文本报告
  cli.py           # run / validate / acceptance / demo
tests/             # 29 个 unittest 用例
docs/DESIGN.md     # 协议、时间线、门禁和真实控制器移植说明
validate.py        # 仓库根 CLI 入口
run_demo.py        # demo 便捷入口
run_checks.sh      # 编译 + 测试 + 验收 + demo 冒烟
pyproject.toml     # 无第三方依赖的打包元数据
```

## 编程使用

```python
from srv6_generation_validator import canonical_scenario, run_simulation
from srv6_generation_validator.verifier import legacy_pathologies_detected

safe = run_simulation(canonical_scenario(seed=7), mode="safe")
legacy = run_simulation(canonical_scenario(seed=7), mode="legacy")

print(safe.ok)                         # True
print(safe.traffic.switch_loss_ratio)  # 0.0
print(safe.convergence.convergence_latency_ms)  # 2500
print(legacy_pathologies_detected(legacy)["all_detected"])  # True
```

## 输入与时间模型

- `dt_ms=50`：每个窗口按 `rate_pps * dt_ms / 1000` 生成整数包数。
- 默认 seed `7` 的关键时间：替换开始 `1000ms`、分区 `1400ms`、West 发布 `1600ms`、
  East 分支 `1800ms`、SID 复用 `2100ms`、旧 binding replay `2300ms`、分区恢复
  `3200ms`、canonical 收敛 `3500ms`。
- seed 改变分区/恢复偏移：`42` 使用最快矩阵，`101` 使用最长分区；所有安全 seed
  均在 5 秒内收敛。
- 五个 flow 中三个属于同一受影响业务 scope-a，但分别位于主头端、East 头端和会话
  恢复头端；`flow-b-reuse` 使用复用 SID 的新租户业务；`flow-c-stable` 是未受影响前缀。

## 测试覆盖

- 有界容器：条目/字节硬上限、LRU 驱逐、队列拒绝和最旧驱逐、四类资源独立预算。
- 安全场景：12 门禁、精确包数、SLA、吞吐、未受影响前缀、资源峰值、replay/分支拒绝、
  最终路由代次。
- 朴素场景：98k/54k/51k 病理包计数、最终三类 route outcome、SLA 违约和负对照证据。
- 协议单元：SID tombstone/incarnation 复用、Safe/Legacy 控制器事件序列、bundle
  跨代组件检测、seed 时间矩阵。
- CLI/战役：子进程 JSON、`validate --strict`、quick acceptance、`--output`、
  三 seed 战役和摘要确定性。

## 兼容性与边界

- 仅使用 Python 标准库；开发验证环境为 Python 3.14.4，`pyproject.toml` 声明
  `requires-python = ">=3.10"`。
- 该工具验证协议与确定性数字，不声称等价于真实硬件转发、控制面分布式共识或
  真实网络遥测；移植到生产时需替换虚拟时钟、内存记账和数据面判定为真实实现。
