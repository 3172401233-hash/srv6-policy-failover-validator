# SRv6 代次失败交接验证器设计

本项目是**纯 Python 标准库的确定性离线参考模型与验收器**。它不连接真实路由器、
不发送 SRv6 报文，也不修改设备配置；所有 SID、段列表、TE 策略、locator binding、
控制消息、路径缓存和流量计数都在进程内建模。核心状态机和门禁可作为真实 SRv6
控制面/头端实现的协议基线与回归测试。

## 1. 故障链建模

内置 `srv6-partition-generation-reuse-replay` 战役按 50ms 虚拟窗口推进：

1. `gen-a-1` 是 scope `scope-a` 的完整代次：TE policy `te-a-g1`、segment list
   `sl-a-g1`、locator binding `lb-a-g1` 和 forwarding intent 全部同代。
2. `t=1000ms` 头端开始同时替换三类对象；`gen-a-2-west` 使用新 SID
   `2001:db8:a1::1`。
3. 两个控制域分区后，West 发布 `gen-a-2-west`，East 发布分支
   `gen-a-2-east`，其交替 SID `2001:db8:a2::2` 没有全局安装。
4. 旧 SID `2001:db8:77::1` 的旧含义 `meaning-a-g1` 被撤销，并以
   `meaning-b-reuse`（incarnation 2）重新分配给 tenant-b 的新业务。
5. 会话恢复重放 `gen-a-1` 的旧 binding/policy。朴素平面接受重放并保留可变
   组件状态；安全平面用单调代次、SID tombstone 和幂等去重拒绝重放。
6. 三类流量分别复现：
   - 主头端拼接 `[Core1, 旧复用 SID(旧含义), 新 A SID]`，在错误 DT4 内层路由中
     形成 `edge-b -> core-1 -> edge-b` 环；
   - East 队列选择未安装的 East 交替 SID，产生黑洞；
   - 会话恢复队列继续用旧 TE 策略选择已复用 SID，被送到 tenant-b 的新 locator，
     判定为跨租户误投。
7. 分区恢复后，安全协调器校验两个分支，隔离 East 分支并发布唯一完整的
   `gen-a-3-canonical`；三个 seed 的收敛延迟分别为 1800/2500/3200ms。

## 2. 完整代次原子性

`GenerationBundle` 把以下四个对象绑定到同一个 `generation_id`：

- `SegmentList`：有序 SID 引用及每个引用的 `meaning_id`；
- `TePolicy`：必须引用同一 bundle 的 segment list；
- `LocatorBinding`：前缀、数字 SID、SID 含义 incarnation、租户和终止节点；
- `ForwardingIntent`：必须引用同一 policy/list/binding。

`completeness_errors()` 检查所有组件代次和交叉引用；`SafeController.commit_bundle()`
还检查每个 SID 含义已分配、未 tombstone，并且数字 SID 当前 incarnation 与引用一致。
只有通过校验的 bundle 才能进入 active 指针。数据面按 scope 读取一个 active bundle，
因此不存在“新 TE policy + 旧 segment list + 旧 binding”的活动路径。

## 3. SID 撤销与复用围栏

数字 IPv6 SID 可以被资源管理器重新分配，但 SID 的**含义身份**不可复用：

- `SidRegistry` 为每个数字 SID 保存有序 `SidIncarnation` 历史；
- 撤销旧含义时将其标记为 `tombstone` 并记录时间；
- 复用同一数字 SID 时创建 `incarnation+1` 的新含义、租户、前缀和节点；
- 旧 policy 中的 `(sid_value, meaning_id)` 解析到 tombstone 或当前不同 incarnation
  时，路径校验判定为 `reused_sid_selected_by_old_policy`；
- 旧 binding 重放带有稳定 dedup key；安全控制器同时检查代次序号和 tombstone，
  只记录审计/拒绝计数，不安装、不复活。

## 4. 分区合并与唯一权威

安全平面采用“主域权威提交 + 分支隔离 + 恢复后规范合并”的确定性规则：

- 分区前 West 为权威主域；West 的完整 `gen-a-2-west` 通过围栏后原子提交。
- East 的同序号分支没有权威 fence，进入 bounded quarantine，不影响转发。
- 分区恢复后，协调器生成序列更高的 `gen-a-3-canonical`，复用已验证的 West 路径和
  当前 SID incarnation，并将旧 West 标记 superseded、East 分支标记 quarantined。
- 每个 scope 最终只有一个 active `generation_id`；报告 SRV6-01/02 直接扫描最后一个
  时间片的全部 flow route。

## 5. 数据面判定

`ForwardingSimulator` 使用拓扑 BFS 计算 underlay 到 SID 节点的路径，并逐段处理：

- 无 active SID binding：`blackhole/unknown_sid`；
- 无 underlay 路径：`unreachable`；
- 重复 SID 处理状态：`forwarding_loop`；
- 最终 `End.DT4` 的租户/前缀与 flow 不一致：`cross_tenant_misdelivery`；
- DT4 出现在非最后段（跨代拼接的典型畸形）：继续模拟内层最长前缀路由，重复边/节点
  判定环，无路由判定黑洞；
- 完整同代路径且终止绑定匹配：`delivered`。

流量按 50ms 窗口和 `rate_pps * dt / 1000` 计算整数包数；同一 cohort 在一个窗口内
使用同一个确定性评估结果。安全战役所有包均送达，因此切换窗口丢包率为 0，满足
`< 0.05%`。

## 6. SLO 与验收门禁

| 门禁 | 阈值/不变量 | seed 7 结果 |
| --- | --- | --- |
| SRV6-01 唯一最终代次 | 每 scope 一个 generation | `gen-a-3-canonical` / `gen-b-reuse-1` / `gen-c-1` |
| SRV6-02 不跨代拼接 | 跨代 route-window = 0，最终无 mixed | PASS |
| SRV6-03 撤销含义不复活 | 旧重放被拒绝，无 mismatch route | rejected=1 |
| SRV6-04 复用 SID 不被旧 policy 选择 | 旧引用 route=0，跨租户/环包=0 | PASS |
| SRV6-05 无环 | loop packets=0 | 0 |
| SRV6-06 无黑洞 | blackhole packets=0 | 0 |
| SRV6-07 跨租户隔离 | cross-tenant packets=0 | 0 |
| SRV6-08 收敛时限 | 首次扰动后 <= 5000ms | 2500ms（矩阵最大 3200ms） |
| SRV6-09 切换丢包 | `< 0.0005` | 0 |
| SRV6-10 吞吐 | 收敛后正常流速率/基线 >= 0.75 | 1.00 |
| SRV6-11 未受影响前缀 | 签名不变、零丢失、吞吐达标 | stable=True |
| SRV6-12 内存上限 | 四类容器峰值不超过 item/byte cap | rejected=0 |

朴素对照平面在同一时间线上产生 98,000 个环包、54,000 个黑洞包、51,000 个跨租户
包，5 秒窗口丢包率 55.1209%，正常流吞吐比 20%，最终仍有三个 A 代次/拼接 route，
因此验收战役要求负对照必须检出全部病理。

## 7. 有界内存

`ResourceManager` 显式持有四类状态：

| 类别 | 默认条目上限 | 默认规范字节上限 | 溢出策略 |
| --- | ---: | ---: | --- |
| `control_messages` | 1024 | 256 KiB | 硬拒绝并计数，提供背压 |
| `path_cache` | 512 | 256 KiB | LRU 驱逐 |
| `pending_bindings` | 128 | 64 KiB | 硬拒绝 |
| `policy_state` | 256 | 256 KiB | 硬拒绝/同 key 覆盖 |

字节预算使用 `canonical_json(record)` 的确定性 UTF-8 长度；条目数和字节数同时检查。
容器记录当前/峰值条目、峰值字节、拒绝和驱逐计数。单元测试直接填满极小预算验证
`ResourceLimitError`、LRU 驱逐和队列上限。

## 8. 复现实验

```bash
python3 -m unittest discover -s tests -v
python3 -m srv6_generation_validator run --mode safe --seed 7
python3 -m srv6_generation_validator run --mode legacy --seed 7
python3 validate.py acceptance --seeds 7,42,101 --fail-on-failure
./run_checks.sh
```

完整战役写入：

- `artifacts/srv6-generation-acceptance.json`：三个 seed 的安全/负对照完整报告；
- `artifacts/srv6-policy-report.json`：seed 7 摘要和门禁。

## 9. 移植到真实控制器的边界

本模型验证协议不变量和调度顺序，不替代真实 SRv6 设备的数据面行为。移植时应把
`GenerationBundle` 作为事务性配置单元，使用两阶段提交/原子指针切换；把
`SidIncarnation`/tombstone 接入全局 SID 资源管理器；把 `Bounded*` 替换为带指标的
真实缓存/队列并暴露 `peak_*`、`rejected`、`evicted`；把虚拟 50ms 窗口替换为真实
遥测和收敛时间戳，并在设备侧做 SRH/路由环检测。
