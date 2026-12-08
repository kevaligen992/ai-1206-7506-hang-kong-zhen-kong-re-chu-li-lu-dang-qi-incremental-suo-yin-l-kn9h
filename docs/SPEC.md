# 航空真空热处理炉档期索引系统 规格与数据契约 (`SPEC.md`)

## 1. 物理量纲与输入契约
| 字段 | 类型 | 单位 / 约束 | 异常拦截码 |
|---|---|---|---|
| `slot_id` | `str` | 非空唯一装炉档期编号，如 `VF04-20261206-01` | `MISSING_SLOT_ID` |
| `furnace_id` | `str` | 真空炉台编号，如 `VAC-04` | `MISSING_FURNACE_ID` |
| `delta_seq` | `int` | 严格 `>= 1` 单调增量序号 | `INVALID_DELTA_SEQ` |
| `hot_zone_temp_c` | `float` | 热区设定温度，`200.0 <= T <= 2200.0` (°C)，有限实数 | `OUT_OF_BAND_TEMP_C` |
| `ultimate_vacuum_pa` | `float` | 极限真空度，`0.0 < P <= 101325.0` (Pa)，有限实数 | `MALFORMED_VACUUM_PA` |
| `quench_gas` | `str` | 淬火介质，归一化后必属 `{N2, Ar, He}` | `UNSUPPORTED_QUENCH_GAS` |
| `alloy_code` | `str` | 合金牌号，经并查集等价类折叠至字典序规范名 | — |
| `process_route` | `str` | 热处理工艺路线，经等价类折叠至规范工艺码 | — |
| `start_utc` / `end_utc` | `str` | ISO-8601 UTC 时间戳，强制半开区间 `start_utc < end_utc` | `INVALID_TIME_WINDOW` |
| `leak_rate_pa_per_h` | `float` | 压升漏率，`>= 0.0` (Pa/h)，超阈值触发墓碑撤单 | `LEAK_RATE_EXCEEDED` |

## 2. 核心数学公式与数值容限
- **位图分桶映射**：
  - 温区带：`[200, 850)` → `TZ_LOW_650_850`，`[850, 1050)` → `TZ_MID_850_1050`，`[1050, 1250)` → `TZ_HIGH_1050_1250`，`[1250, 2200]` → `TZ_ULTRA_1250_1450`。
  - 真空度分级：`<= 1e-2 Pa` → `VAC_ULTRA_HIGH`，`<= 1e-1 Pa` → `VAC_HIGH`，`<= 1.0 Pa` → `VAC_MEDIUM`，`> 1.0 Pa` → `VAC_LOW`。
- **半开区间重叠判定**：给定档期 $A=[s_A, e_A)$ 与故障窗 $B=[s_B, e_B)$，重叠当且仅当 $s_A < e_B \land s_B < e_A$。
- **多路 RRF + IPS 融合**：
  $$\text{RRF}(d) = \sum_{r \in \{\text{hotzone}, \text{sparse}\}} \frac{w_r}{k_{\text{rrf}} + \text{rank}_r(d)} \cdot \frac{1}{p(\text{pos}_r(d))}$$
  其中 $k_{\text{rrf}} > 0$，$p(\text{pos}) = \max(p_{\min}, \text{pos}^{-\eta})$ 为曝光倾向度。正定标倍数缩放任一路原始分不改变排序。
- **Welford 单趟中心化归一化**：
  $$\mu_t = \mu_{t-1} + \frac{x_t - \mu_{t-1}}{t}, \quad M_{2,t} = M_{2,t-1} + (x_t - \mu_{t-1})(x_t - \mu_t), \quad \sigma = \sqrt{\max(0, M_{2,n}/n) + \epsilon}$$
  对含 $10^5$ 量级常偏置序列与 `Decimal` 50 位精度参考基线误差 `< 1e-6`；`batch=1` 与混合填充 `batch=8` 逐候选得分差 `< 1e-9`。
- **离线评测指标**：
  - `MRR`, `NDCG@k`, `Recall@k` 仅在 `relevant_ids` 非空查询上取均值；空相关集标为 `EMPTY_RELEVANT_SET`，空预测集标为 `EMPTY_PREDICTIONS`，全非相关命中标为 `ALL_NEGATIVE_BUCKET`。

## 3. 世代锁与审计哈希链契约
- SQLite `furnace_generations` 锁定行通过 `BEGIN IMMEDIATE` 校验 `expected_version == version_seq`，不匹配则返回 `STALE_GENERATION_CONFLICT`。
- `vac_publish_ledger` 每条记录计算 `entry_hash = SHA256(canonical_json(seq, prev_hash, event_type, config_hash, payload))`，并校验与前驱链头逐条串联一致。

## 4. 规则包切换、档期回执与晚到复检契约
- **规则包 `RuleBundle`**：一次检索/校准共用的不可变参数集，含 `max_leak_rate_pa_per_h`、`rrf_k`、`hotzone_weight`、`sparse_weight`、`ips_decay_gamma`、`ips_min_propensity`、`feature_weights`、`calibrator_temperature`、`welford_eps` 与 `policy_version`；`rule_fingerprint = SHA256(canonical_json(normalize(params)))`，与世代号/槽位集无关，回滚后同参即同指纹。
- **收紧即退出**：切换到更小漏率上限时，对 `FurnaceDeltaStreamService.current_slots()` 全量重判，凡 `slot.leak_rate_pa_per_h > new_limit` 且无墓碑者写入 `reason=rule_threshold_tightened`、`incident_id=RULE-SWITCH:<receipt_id>` 的墓碑，并 `sync_revoked_set` 到位图与 WAL 世代；这些档期在热区倒排与稀疏融合两路召回前被过滤，校准仅消费召回候选，故同时退出排序校准。
- **回执 `RuleSwitchReceipt`**：`receipt_hash = SHA256(canonical_json(content))`（不含回执自身台账指针）；必含 `exited_evidence`（逐档 `leak_rate/threshold_before/threshold_after/exceed_by`）、`exited_slot_ids`、`lifted_slot_ids`、`restored_slot_ids`、`queryable_slot_ids`、`exclusion_verification`（注册表/位图/墓碑三层实况）、`reconciliation.matches_live` 以及绑定 `RULE_SWITCH_COMMIT`/`RULE_ROLLBACK`/`RULE_SWITCH_RECEIPT` 台账事件的 `ledger`/`receipt_ledger`。`verify_receipt` 重算哈希、校验哈希链与事件绑定，并重新对账实时可查集。
- **并发同版**：编排层单一 `threading.RLock` 覆盖 `search_slots` 的「读世代→检索→校准」与 `switch_rules`/`rollback_rules`/`submit_recheck` 全流程；`QuenchSlotSearchService.search(rule_bundle=...)` 与 `ChargeFitCalibratorService.score_single_request(rule_bundle=...)` 显式使用同一冻结包，响应回带 `rule_fingerprint` 与 `config_hash`。
- **回滚恢复全套规则**：每次世代提交的历史快照 `snapshot_json.metadata.rule_bundle` 持久化完整规则映射；`rollback_to_version` 以目标版本的 `rule_bundle` 重算 `config_hash` 并下发撤单器阈值、检索融合/IPS 参数与校准参数，再恢复该版本墓碑快照与位图吊销集。
- **晚到复检 `LeakRecheckRecord`**：范围为显式 `slot_id`（须在当前槽位注册表中）或 `furnace_id` + UTC 半开窗 `[start,end)`（复用 `half_open_windows_overlap`）；解析结果即「复检仍管哪些档期」，空范围出具 `governed_slot_ids=[]` 的可核对回执。判定一律使用处理时刻的当前 `RuleBundle` 阈值（严格 `measured > limit` 为超标）；`RecheckReceipt.alternative_evaluations` 列出同一测量在系统已知各版规则下的结论，回执 `queryable_slot_ids` 与实时 `revoker.filter_active_slots(delta_stream.current_slots())` 必须一致。
